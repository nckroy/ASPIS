// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `call-server` target: a server's runtime,
//! [`aspis_call::server::Core`], against a script of what its clients, the
//! kernel, its spawner and the clock do to it (ADR 0071; ADR 0072; ADR
//! 0068, rules 4 and 5; C18).
//!
//! Every client picks every octet it sends, so a script's records are of
//! two kinds. A **shaped** message names a method, a request ID and a
//! deadline by small numbers, so that a mutation still makes a request that
//! runs, comes again, or fills a table. A **raw** one is any octets, on any
//! badge, with any capabilities.
//!
//! ```text
//! input  = profile *record
//! record = op length(u16) payload        ; at most 256 of them
//! ```
//!
//! The server is `aspis_call`'s own fixture (its `testing` feature), whose
//! ledger of capabilities stops at a use after a delete, a second delete or
//! a gained right. After every record:
//!
//! 1. each message on a client's badge has exactly one answer, which
//!    decodes, matches the grammar (checked on one record in 16) and names
//!    the request's method, or 0 only in an error to a request that has
//!    none;
//! 2. an error reply is an envelope that says refused or failed, and
//!    refused only when nothing ran;
//! 3. the answer is what [`Model`] says, which keeps every request without
//!    a bound and works the bounds out from the limits alone. A message the
//!    model has no words for is held to the other checks, and once it
//!    changed the server's state, so is the rest of the script. Those are
//!    whatever the session that mints the server's grants is asked, among
//!    others;
//! 4. what the server holds, account by account and slot by slot, is what
//!    the model says, and a client never gets the right to receive;
//! 5. a stream that ends wakes whoever waits for its eventcount;
//! 6. a buffer that the server lent keeps its octets until it is taken
//!    back, which it is only for the same badge, or once its loan or its
//!    badge has ended;
//! 7. the kernel's own message never gets an error reply, and the reply
//!    objects held are counted;
//! 8. the badges of an answer that nobody got end when no retry can ask for
//!    them, and not before. So does a grant that allows nothing yet;
//! 9. at the end every session ends, and nothing is left: no answer, no
//!    mark, no stream, and no slot more than at the start.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aspis_call::{
    MAX_CAPS, MAX_INLINE,
    accounts::{Kind, Payer},
    badge::{Badge, BadgeKind},
    cache::ConfirmToken,
    header::{Answer, Cancel, Info, Message, REQUEST_WORDS, RequestId, kind},
    limits::{Bound, Limits, Table},
    port::Port,
    protocol::ProtocolRequest,
    spill::SpillRef,
    stream::{EndReason, StreamOpen},
    streams::Pulled,
    testing::{
        fixtures::{self, Ask, COUNTER, EVENT, FAULT, OWN_SLOTS, how, method},
        model::{Model, Named, Sent, Took, What},
        net::{Came, Desk, Got, LIMITS, T, request},
        port::{Cap, EVENTCOUNT, MEMORY},
    },
};
use aspis_interfaces::aspis::bind::{
    grants::v1::{self as grants, methods as minter},
    v1::methods::bind,
};
use idl_rt::{
    cap::{CapIn, Rights},
    error::Outcome,
    view::{Seq, Str, Unknown},
    wire::{EncodeCx, EncodeError, Writer},
};

use crate::{
    generate::{Source, SplitMix64},
    oracle,
};

/// The longest script: 64 KiB, and 1 KiB past it.
pub const SERVER_MAX: usize = (64 << 10) + 1024;
/// The most records a script runs.
pub const RECORDS: usize = 256;

/// `call-server`'s records, by op modulo their number.
pub mod op {
    /// `badge method how n id deadline(u16) fate`, then what each
    /// capability is. A bind's `how` picks the groups it asks for.
    pub const SHAPED: u8 = 0;
    /// `badge caps`, then the message's octets. Of `caps`, bit 7 says that a
    /// body in memory comes too, bit 6 that nobody gets the answer, and the
    /// rest, modulo 5, how many capabilities do.
    pub const RAW: u8 = 1;
    /// `counts(u32)`: the clock goes on.
    pub const PASS: u8 = 2;
    /// `which`: the kernel says that a caller has an answer, or says so
    /// again.
    pub const CONFIRM: u8 = 3;
    /// `grant`: the spawner ends a grant's sessions.
    pub const END: u8 = 4;
    /// `stream what`: an item, or the last one.
    pub const FEED: u8 = 5;
    /// `value thaws`, then the message's octets, or none for a fault's.
    pub const KERNEL: u8 = 6;
    /// `takes(u16) room`: how long the next method runs, and how many
    /// capabilities the kernel can still make for it, or that it doesn't
    /// take the next buffer back.
    pub const SLOW: u8 = 7;
    pub const COUNT: u8 = 8;
}

/// The kinds of `call-server`: each error it answers with, by the runtime's
/// name for it, and what else the script saw.
pub const SERVER_KINDS: &[&str] = &[
    // `aspis.rpc`'s errors, and the fixture's own.
    "malformed",
    "protocol_unsupported",
    "too_large",
    "field_too_new",
    "no_such_method",
    "method_not_granted",
    "capability_rights",
    "session_ended",
    "request_id_conflict",
    "overloaded",
    "resource_limit",
    "no_such_stream",
    "no_such_object",
    "version_unsupported",
    "token_rejected",
    "no_memory",
    "internal",
    "local_only",
    "own",
    // What the minter answers with, and does.
    "number_in_use",
    "no_such_grant",
    "no_such_group",
    "too_many_grants",
    "already_allowed",
    "remote_unsupported",
    "no_such_interface",
    "minted",
    "allowed",
    "minter-ended",
    "mint-ended",
    "mint-asker-ended",
    // What a message is, and what it got.
    "raw-refused",
    "raw-accepted",
    "late",
    "ran",
    "one-way-ran",
    "bound",
    "dup",
    "exported",
    "peer-believed",
    "canceled",
    "closed",
    "replayed",
    "mark-seen",
    "opened",
    "item",
    "end",
    "ready",
    "request-spilled",
    "reply-spilled",
    "gave-3",
    "lost",
    "unheard-ended",
    "unheard-expired",
    "unheard-closed",
    "method-0",
    // Long bodies, and the buffers for them.
    "stored",
    "lent",
    "item-lent",
    "no-buffer",
    "item-refused",
    "buffer-lost",
    // What else happened.
    "confirmed",
    "confirmed-late",
    "end-sessions",
    "kernel-answered",
    "kernel-event",
    "kernel-held",
    "kernel-stall",
    "own-fault",
    "past-the-model",
    "too-many-records",
];

/// The limits a script runs with, by octet 0 modulo their number.
pub fn profile(n: u8) -> Limits {
    match n % 3 {
        0 => LIMITS,
        // Floors alone: nothing to share.
        1 => Limits {
            slots: 10 + 3 + 3 * 4,
            badges: Bound { floor: 2, max: 3 },
            held: Bound { floor: 1, max: 3 },
            streams: Bound { floor: 1, max: 1 },
            cells: Table {
                total: 8,
                floor: 2,
                max: 3,
            },
            marks: Table {
                total: 8,
                floor: 2,
                max: 2,
            },
            badges_per_session: 2,
            cells_per_badge: 2,
            marks_per_badge: 1,
            streams_per_session: 1,
            ..LIMITS
        },
        // No spare reply object, and little room for long answers.
        _ => Limits {
            spare_replies: 0,
            spilled_per_account: 4_096,
            expiry_per_message: 1,
            ..LIMITS
        },
    }
}

/// What a server's grants allow, by octet 0 divided by 3, modulo 4: the
/// whole counter, or grant 1 its first major and grant 2 the `rare` group of
/// that, or no grant 2 yet, so that the minter has room for one, or grant 1
/// for a network server, which only then the server takes.
const NARROW: u8 = 1;
const TWO_GRANTS: u8 = 2;
const REMOTE: u8 = 3;

const RARE: Named = Named {
    all: false,
    rare: true,
};

/// The groups that a shaped bind can ask for: more often the whole
/// interface.
const GROUPS: [Option<Named>; 8] = {
    const fn some(all: bool, rare: bool) -> Option<Named> {
        Some(Named { all, rare })
    }
    [
        None,
        None,
        None,
        None,
        some(true, false),
        some(false, true),
        some(true, true),
        some(false, false),
    ]
};

fn encoded(f: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = vec![0; 900];
    let mut w = Writer::new(&mut buf);
    f(&mut w).expect("it fits");
    let n = w.len();
    buf.truncate(n);
    buf
}

/// The bind that [`What::Bind`] stands for.
fn bind_body(groups: Option<Named>) -> Vec<u8> {
    let names: Vec<Str<'_>> = groups.map_or(vec![], |g| {
        let all = [(g.all, "all"), (g.rare, "rare")];
        all.iter().filter(|g| g.0).map(|g| g.1.into()).collect()
    });
    let req = bind::Request {
        object: None,
        interface: COUNTER.id,
        major: 1,
        minimum_minor: 0,
        groups: groups.map(|_| Seq::Slice(&names)),
        credentials: None,
        label: "client".into(),
        unknown_: Unknown::default(),
    };
    encoded(|w| req.encode(w, &EncodeCx::ANY))
}

/// What a shaped record's method octet picks: a number of the interface's,
/// or one of the protocol's methods.
#[derive(Clone, Copy)]
enum Pick {
    Own(u16),
    Bind,
    Dup,
    Close,
    Cancel,
    Next,
    StreamClose,
    StreamReady,
    Exported,
}

/// A method that the counter doesn't have.
const UNKNOWN: u16 = 12;

/// More of the binds and the pulls.
const PICKS: [Pick; 26] = [
    Pick::Own(method::RUN),
    Pick::Own(method::PEEK),
    Pick::Own(method::NOTE),
    Pick::Own(method::TAKE),
    Pick::Own(method::GIVE),
    Pick::Own(method::OPEN),
    Pick::Own(method::WATCH),
    Pick::Own(method::BIG),
    Pick::Own(method::SET),
    Pick::Own(method::LATER),
    Pick::Own(method::RARE),
    Pick::Own(UNKNOWN),
    Pick::Bind,
    Pick::Bind,
    Pick::Dup,
    Pick::Close,
    Pick::Cancel,
    Pick::Next,
    Pick::Next,
    Pick::StreamClose,
    Pick::StreamReady,
    Pick::Own(method::STORE),
    Pick::Own(method::VIEW),
    Pick::Own(method::SCAN),
    Pick::Own(method::HERE),
    Pick::Exported,
];

/// An open stream, as its client knows it.
#[derive(Clone, Copy)]
struct Watched {
    badge: u64,
    id: u32,
    cookie: u64,
    after: u64,
}

/// A buffer that the server lent.
struct Lent {
    badge: u64,
    until: u64,
    body: Vec<u8>,
}

/// A wrong server, for the tests of this target's checks: it may change an
/// answer, and how many methods the message ran, before they are checked.
pub type Wrong<'w> = &'w dyn Fn(&mut Vec<u8>, &mut u32);

/// What the server hears of an answer that nobody got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// Which answer it was, as the transport says it.
    Right,
    /// Nothing, as if the transport had forgotten.
    Nothing,
    /// Not that the answer is kept.
    NotKept,
}

/// The kept answer of a mint, whose grant allows nothing yet.
struct Mint {
    number: u32,
    /// The badge and the request ID that asked.
    by: u64,
    id: [u8; 16],
    /// The last count at which a retry can come. The deadline is the client's
    /// choice, so this can lie past the end of a 64-bit count, and is exact.
    expires: u128,
    token: Option<ConfirmToken>,
    /// Nobody got it the last time that it was sent.
    unheard: bool,
}

struct World<'w> {
    wrong: Wrong<'w>,
    told: Told,
    desk: Desk,
    limits: Limits,
    /// None once the server took something that the model has no words for.
    model: Option<Model>,
    /// The badge of the session that mints grants.
    minter: u64,
    /// The first three grants', minted or not.
    grants: Vec<u64>,
    /// The numbers of all that are there.
    minted: Vec<u32>,
    /// Those that ended.
    gone: BTreeSet<u32>,
    /// The answers that gave them, as long as they matter.
    mints: Vec<Mint>,
    /// The badges of the session that mints.
    minters: Vec<u64>,
    /// The badges that clients had, the newest last.
    sessions: Vec<u64>,
    streams: VecDeque<Watched>,
    /// Each open stream's eventcount, by the stream's cookie, and how often
    /// it was advanced.
    counts: BTreeMap<u64, (Cap, u64)>,
    /// What confirms the last answers, with the model's place of each.
    tokens: VecDeque<(ConfirmToken, Option<u64>)>,
    /// Who has each buffer that isn't free.
    lent: BTreeMap<u8, Lent>,
    start: usize,
    kinds: Vec<&'static str>,
}

/// What a client does with its answer.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    /// The kernel says that it has it.
    Confirmed,
    /// It has it, and the kernel may say so later.
    Later,
    /// Nobody has it.
    Lost,
}

impl World<'_> {
    fn new(first: u8, wrong: Wrong<'_>, told: Told) -> World<'_> {
        let (limits, variant) = (profile(first), first / 3 % 4);
        let mut desk = Desk::new(limits);
        let port = desk.port.clone();
        let mut model = Model::new(limits, T, [24, 20, 40]);
        if first % 3 == 1 {
            // Nothing to share here either.
            let own = Table {
                total: limits.accounts() - 1,
                floor: 1,
                max: 1,
            };
            desk.net.borrow_mut().set_buffers(own);
            model.set_buffers(own);
        }
        let mut grants = Vec::new();
        let mut minted = Vec::new();
        for n in 0..3 {
            grants.push(Badge::grant(n).0);
            if (variant, n) == (TWO_GRANTS, 2) {
                continue;
            }
            let part = [Str::from("rare")];
            let allows = (variant == NARROW && n == 2).then_some(RARE);
            let g = match (variant, n) {
                (NARROW, 1) => desk.grant_of(n, None, &[(1, None)]),
                (NARROW, 2) => desk.grant_of(n, None, &[(1, Some(&part))]),
                (REMOTE, 1) => desk.remote_grant(n, None),
                _ => desk.grant(n, None),
            };
            assert_eq!(desk.badge(g).0, grants[n as usize]);
            model.granted(grants[n as usize], n as usize + 1, allows);
            if (variant, n) == (REMOTE, 1) {
                model.remote_grant(grants[1]);
            }
            minted.push(n);
        }
        let start = port.slots();
        assert_eq!(start, OWN_SLOTS + 1 + minted.len());
        let minter = desk.net.borrow().minter;
        let minter = desk.badge(minter).0;
        World {
            wrong,
            told,
            desk,
            limits,
            model: Some(model),
            minter,
            grants,
            minted,
            gone: BTreeSet::new(),
            mints: Vec::new(),
            minters: vec![minter],
            sessions: Vec::new(),
            streams: VecDeque::new(),
            counts: BTreeMap::new(),
            tokens: VecDeque::new(),
            lent: BTreeMap::new(),
            start,
            kinds: Vec::new(),
        }
    }

    fn now(&self) -> u64 {
        self.desk.port.now()
    }

    /// The badge an octet picks: the grants, the newest sessions, the one
    /// that mints, and a few that are nobody's.
    fn badge(&self, n: u8) -> u64 {
        match n {
            0..=2 => self.grants[usize::from(n)],
            // No badge, a kind that no server mints, a session that no
            // script gets far enough to make, and a grant never minted.
            3 => 0,
            4 => u64::MAX,
            5 => self.minter,
            6 => 1 << 61 | 1 << 48 | 1,
            255 => Badge::grant(9).0,
            _ => {
                let n = usize::from(n - 7);
                let from = self.sessions.len().saturating_sub(8);
                let near = &self.sessions[from..];
                near.get(n % near.len().max(1))
                    .copied()
                    .unwrap_or(self.grants[0])
            }
        }
    }

    /// A capability as it arrives, and what its client deletes after.
    fn cap(&self, n: u8) -> (CapIn<Cap>, Option<Cap>) {
        let port = &self.desk.port;
        let made = match n % 6 {
            0 | 1 => return (CapIn::Own(self.badge(n / 6)), None),
            2 => port.object(MEMORY, Rights::READ, false),
            3 => port.object(MEMORY, Rights::WRITE, false),
            4 => port.object(EVENTCOUNT, Rights::READ, false),
            _ => port.foreign(false),
        };
        (port.arrive(made), Some(made))
    }

    /// Runs one record.
    fn step(&mut self, op: u8, p: &[u8], sample: bool) {
        let at = |i: usize| p.get(i).copied().unwrap_or(0);
        let wide = |i: usize| u16::from_be_bytes([at(i), at(i + 1)]);
        match op % op::COUNT {
            op::SHAPED => self.shaped(p, sample),
            op::RAW => {
                let badge = self.badge(at(0));
                let caps = p.get(2..).unwrap_or(&[]);
                let n = usize::from((at(1) & 0x3F) % 5).min(caps.len());
                let (picks, octets) = caps.split_at(n);
                let mut caps: Vec<_> = picks.iter().map(|n| self.cap(*n)).collect();
                let octets = &octets[..octets.len().min(2048)];
                // A body that spilled comes in the last one.
                if at(1) & 0x80 != 0 {
                    let object = self.desk.port.new_body(&vec![0x5A; 1200], false);
                    caps.push((self.desk.port.arrive(object), Some(object)));
                }
                let fate = match at(1) & 0x40 {
                    0 => Fate::Confirmed,
                    _ => Fate::Lost,
                };
                self.message(badge, octets, caps, None, fate, sample);
            }
            op::PASS => {
                let by = u32::from_be_bytes([at(0), at(1), at(2), at(3)]);
                self.desk.port.pass(u64::from(by % 400_000));
            }
            op::CONFIRM => {
                if !self.tokens.is_empty() {
                    let i = usize::from(at(0)) % self.tokens.len();
                    let (token, birth) = self.tokens[i];
                    self.confirm(token, birth);
                }
            }
            op::END => self.end(usize::from(at(0) % 3)),
            op::FEED => self.feed(at(0), at(1)),
            op::KERNEL => self.kernel(at(0), at(1), p.get(2..).unwrap_or(&[])),
            _ => {
                let mut net = self.desk.net.borrow_mut();
                net.shop.takes = u64::from(wide(0));
                let room = at(2);
                if room & 0x80 != 0 {
                    // The model's kernel never runs out.
                    self.model = None;
                    self.desk.port.leave_room(Some(u32::from(room & 3)));
                }
                self.desk.port.break_buffers(u32::from(room >> 6 & 1));
            }
        }
        if op % op::COUNT <= op::RAW {
            // What a slow record said holds for one message.
            self.desk.port.leave_room(None);
            self.desk.port.break_buffers(0);
            self.desk.net.borrow_mut().shop.takes = 0;
        }
        self.balance();
    }

    fn shaped(&mut self, p: &[u8], sample: bool) {
        let at = |i: usize| p.get(i).copied().unwrap_or(0);
        let mut badge = self.badge(at(0));
        let n = u32::from(at(3));
        let stream = match usize::from(at(3) >> 4) {
            i if i < self.streams.len() => Some(self.streams[i]),
            _ => None,
        };
        let (mut caps, mut arg) = (Vec::new(), None);
        // The model knows the arguments that `take` asks for, whether the
        // first one's session lives or not.
        let mut right = true;
        let what = match PICKS[usize::from(at(1)) % PICKS.len()] {
            Pick::Own(m) => {
                let how = match at(2) & 7 {
                    1 => how::REFUSE,
                    2 => how::FAIL,
                    3 => how::ABANDON,
                    4 => how::LATE_FAIL,
                    _ => how::REPLY,
                };
                let count = if m == method::TAKE { at(8) % 4 } else { 0 };
                for i in 0..count {
                    let pick = at(9 + usize::from(i));
                    let (c, made) = self.cap(pick);
                    right &= match (i, &c) {
                        (0, CapIn::Own(b)) => {
                            arg = Some(*b);
                            true
                        }
                        (0, _) => false,
                        (1, _) => pick % 6 == 2,
                        (_, CapIn::Own(b)) => self.desk.net.borrow().core.knows(*b),
                        _ => pick % 6 == 5,
                    };
                    caps.push((c, made));
                }
                let n = match m {
                    method::GIVE => n % 4,
                    method::BIG | method::STORE | method::VIEW => n * 16,
                    _ => n,
                };
                let ask = Ask {
                    how,
                    n,
                    caps: count,
                };
                What::Counter {
                    method: m,
                    ask,
                    arg,
                }
            }
            Pick::Bind => What::Bind {
                groups: GROUPS[usize::from(at(2) & 7)],
            },
            Pick::Dup => What::Dup,
            Pick::Close => What::Close,
            Pick::Cancel => What::Cancel,
            // One of a few nodes, so that a badge is named twice.
            Pick::Exported => What::Exported {
                peer: [at(3) & 3; 32],
            },
            Pick::Next | Pick::StreamClose | Pick::StreamReady if stream.is_none() => {
                What::StreamClose { stream: 1 + n }
            }
            Pick::Next => {
                let s = stream.expect("checked");
                badge = s.badge;
                What::Next {
                    stream: s.id,
                    after: s.after,
                    credit: 1 + (n & 0xF),
                }
            }
            Pick::StreamClose => {
                let s = stream.expect("checked");
                badge = s.badge;
                What::StreamClose { stream: s.id }
            }
            Pick::StreamReady => {
                let s = stream.expect("checked");
                badge = s.badge;
                What::StreamReady { stream: s.id }
            }
        };
        let mut id = [0x33; 16];
        id[15] = at(4);
        if at(4) == 0xFF {
            id = [0; 16];
        }
        let late = u64::from(u16::from_be_bytes([at(5), at(6)]));
        let deadline = match late {
            0 => 0,
            1 => self.now(),
            // Nearer than the window, and past it.
            n => self.now() + n * 3,
        };
        let fate = match at(7) & 3 {
            0 | 1 => Fate::Confirmed,
            2 => Fate::Later,
            _ => Fate::Lost,
        };
        let mut sent = Sent {
            badge,
            id,
            deadline,
            long: false,
            what,
        };
        let mut octets = octets(&sent);
        // The same request, with its body in memory, if a message has room
        // for the object. One that no message holds has to.
        if (at(7) & 4 != 0 || octets.len() > MAX_INLINE)
            && caps.len() < usize::from(MAX_CAPS)
            && matches!(sent.what, What::Counter { .. } | What::Bind { .. })
        {
            let body = octets.split_off(usize::from(REQUEST_WORDS) * 8);
            let object = self.desk.port.new_body(&body, false);
            caps.push((self.desk.port.arrive(object), Some(object)));
            octets[3] |= 1;
            let at = SpillRef {
                offset: 0,
                length: body.len() as u64,
            };
            let mut buf = [0; 16];
            at.encode(&mut Writer::new(&mut buf)).expect("16 octets");
            octets.extend(buf);
            sent.long = true;
            self.kinds.push("request-spilled");
        }
        // It binds on grants alone, and calls the counter's own on sessions alone.
        // The model knows nothing of the session that mints.
        right &= badge != self.minter;
        right &= match sent.what {
            What::Bind { .. } => !self.sessions.contains(&badge),
            What::Counter { method: m, .. } => m != UNKNOWN && !self.grants.contains(&badge),
            _ => true,
        };
        let sent = right.then_some(sent);
        self.message(badge, &octets, caps, sent, fate, sample);
    }

    /// The server gets a message, and answers it.
    fn message(
        &mut self,
        badge: u64,
        octets: &[u8],
        caps: Vec<(CapIn<Cap>, Option<Cap>)>,
        sent: Option<Sent>,
        fate: Fate,
        sample: bool,
    ) {
        let port = self.desk.port.clone();
        let brought = caps.len();
        let (caps, made): (Vec<_>, Vec<_>) = caps.into_iter().unzip();
        let from = self.now();
        self.end_mints(from);
        let anyone = self.desk.net.borrow().core.knows(badge);
        let (came, ran) = {
            let mut net = self.desk.net.borrow_mut();
            let before = net.shop.total;
            let came = net.receive(badge, octets, &caps);
            (came, net.shop.total - before)
        };
        for c in made.into_iter().flatten() {
            port.client_delete_any(c);
        }
        let Came::Answer {
            octets: mut answer,
            caps,
            confirm,
        } = came
        else {
            panic!("a client's message got {came:?}");
        };
        for (i, went) in port.readied() {
            if !went {
                self.kinds.push("buffer-lost");
            }
            // Nobody else may still count on what is in it.
            if let Some(l) = self.lent.remove(&i) {
                let theirs = l.badge != badge && l.until > from;
                assert!(
                    !theirs || !self.desk.net.borrow().core.knows(l.badge),
                    "buffer {i} was taken back while it was lent"
                );
            }
        }
        let mut ran = ran;
        (self.wrong)(&mut answer, &mut ran);
        if sample {
            // The grammar's bodies are any octets, which name nothing.
            assert!(
                oracle::grammar_accepts("call-header", "ipc-message", &answer),
                "an answer that the grammar refuses: {answer:02x?}"
            );
        }
        let caps = self.desk.net.borrow_mut().hand_over(&caps, None);
        let body = caps.last().and_then(|c| port.body(*c));
        let spare = caps.last().copied().filter(|_| body.is_some());
        let got = Got::read(&answer, caps, body);
        if let Some(i) = got.object.and_then(|c| port.buffer_of(c)) {
            let l = Lent {
                badge,
                until: self.now() + T.loan(got.body.len() as u32),
                body: got.body.clone(),
            };
            let before = self.lent.insert(i, l);
            assert!(before.is_none(), "buffer {i} was never taken back");
            self.kinds.push(match got.answer {
                Answer::Item => "item-lent",
                _ => "lent",
            });
        }
        let asked = octets
            .get(4..6)
            .map_or(0, |m| u16::from_be_bytes([m[0], m[1]]));
        assert_eq!(got.method, asked, "the answer names another method");
        assert!(asked != 0 || got.error.is_some(), "a reply to method 0");
        if let Some(e) = &got.error {
            assert!(matches!(e.outcome, Outcome::Refused | Outcome::Failed));
            assert!(e.outcome == Outcome::Failed || ran == 0, "refused, and ran");
        }
        assert!(ran <= 1, "one message ran {ran} methods");
        assert!(!got.replayed || ran == 0, "a replay ran something");
        for c in &got.caps {
            let r = port.rights(*c).expect("just given");
            assert!(
                port.badge(*c).is_none() || !r.contains(Rights::READ),
                "a client got the right to receive"
            );
        }
        let took = Took {
            from,
            to: self.now(),
            ran,
        };
        if self.minters.contains(&badge) {
            self.minted(badge, octets, &got, fate, confirm);
        }
        self.end_mints(from);
        self.check_grants();
        if badge == self.minter {
            self.saw_minter(&got);
        }
        let shaped = sent.is_some();
        let sent = sent.or_else(|| self.read(badge, anyone, octets, brought));
        self.saw(octets, shaped, sent.as_ref(), &got, ran, spare.is_some());
        let mut birth = None;
        match (&mut self.model, &sent) {
            (Some(m), Some(s)) => {
                if let Err(e) = m.check(s, &got, took, &port) {
                    panic!("{e}\n{s:?}");
                }
                birth = m.birth(s);
            }
            // It changed nothing, whatever it was.
            (Some(m), None) if got.error.is_some() && ran == 0 => {
                if let Err(e) = m.refused(badge, from, &port) {
                    panic!("{e}");
                }
            }
            (Some(_), None) => {
                self.kinds.push("past-the-model");
                self.model = None;
            }
            (None, _) => {}
        }
        self.saw_ended();
        port.take_readied();
        if let Some(c) = spare {
            port.client_delete_any(c);
        }
        if fate == Fate::Lost {
            self.kinds.push("lost");
            let badges = got.caps.iter().filter_map(|c| port.badge(*c));
            if let Some(m) = &mut self.model {
                m.unheard(confirm.and(birth), badges);
            }
            let core = &mut self.desk.net.borrow_mut().core;
            match self.told {
                Told::Right => core.unheard(confirm),
                Told::Nothing => {}
                Told::NotKept => core.unheard(None),
            }
        } else {
            self.learn(badge, octets, &got);
        }
        for c in &got.caps {
            port.client_delete_any(*c);
        }
        if let Some(t) = confirm {
            assert!(
                !matches!(&got.error, Some(e) if e.outcome == Outcome::Refused),
                "a refusal is kept"
            );
            if fate == Fate::Confirmed {
                self.confirm(t, birth);
            }
            self.tokens.push_back((t, birth));
            if self.tokens.len() > 16 {
                self.tokens.pop_front();
            }
        }
    }

    /// What the session that mints was answered.
    fn minted(
        &mut self,
        by: u64,
        octets: &[u8],
        got: &Got,
        fate: Fate,
        token: Option<ConfirmToken>,
    ) {
        let Ok(Message::Request(r)) = Message::decode(octets) else {
            return;
        };
        let (id, unheard) = (r.head.id.0, fate == Fate::Lost);
        for b in got.caps.iter().filter_map(|c| self.desk.port.badge(*c)) {
            let Some(BadgeKind::Grant(number)) = b.kind() else {
                self.minters.push(b.0);
                continue;
            };
            if got.replayed {
                let mut all = self.mints.iter_mut();
                if let Some(m) = all.find(|m| (m.by, m.id) == (by, id)) {
                    m.unheard = unheard;
                }
                continue;
            }
            assert!(!self.minted.contains(&number), "{number} is given twice");
            self.minted.push(number);
            self.mints.push(Mint {
                number,
                by,
                id,
                expires: match r.head.deadline {
                    0 => u128::from(self.now()) + u128::from(T.window),
                    d => u128::from(d) + u128::from(T.allowance),
                },
                token,
                unheard,
            });
        }
        // Whoever allows it something knows it, with its answer or without.
        if got.method == minter::allow::NUMBER && got.is_reply() {
            let n = r
                .body
                .inline()
                .first_chunk()
                .map(|n| u32::from_be_bytes(*n));
            self.mints.retain(|m| Some(m.number) != n);
        }
    }

    /// The grants of answers that nobody got, and that nobody can ask for any
    /// more at `now`, end with this message.
    fn end_mints(&mut self, now: u64) {
        let net = self.desk.net.borrow();
        let (mut kinds, mut ended) = (Vec::new(), Vec::new());
        self.mints.retain(|m| {
            let how = match u128::from(now) > m.expires {
                true => "mint-ended",
                false if !net.core.knows(m.by) => "mint-asker-ended",
                false => return true,
            };
            if m.unheard {
                kinds.push(how);
                ended.push(m.number);
            }
            false
        });
        self.minted.retain(|n| !ended.contains(n));
        self.gone.extend(ended);
        self.kinds.extend(kinds);
    }

    /// The grants that are there are those that the script knows.
    fn check_grants(&self) {
        let net = self.desk.net.borrow();
        let reg = net.core.registry();
        for n in &self.minted {
            assert!(reg.grant_of(*n).is_some(), "grant {n} ended");
        }
        for n in self.gone.iter().filter(|n| !self.minted.contains(n)) {
            assert!(reg.grant_of(*n).is_none(), "grant {n} stays");
        }
    }

    /// The model's words for a raw message, if it has them. `anyone` says
    /// whether the badge was somebody's when it came.
    fn read(&self, badge: u64, anyone: bool, octets: &[u8], brought: usize) -> Option<Sent> {
        // Nothing of a message is read on a badge that is nobody's.
        let nobody = Sent {
            badge,
            id: [0; 16],
            deadline: 0,
            long: false,
            what: What::Dup,
        };
        if !anyone {
            return Some(nobody);
        }
        if badge == self.minter {
            return None;
        }
        let r = match Message::decode(octets).ok()? {
            Message::Request(r) => r,
            Message::Cancel(c) if brought == 0 => {
                return Some(Sent {
                    id: c.id.0,
                    what: What::Cancel,
                    ..nobody
                });
            }
            _ => return None,
        };
        if brought != 0 || r.body.is_spilled() {
            return None;
        }
        let sent = |what| Sent {
            badge,
            id: r.head.id.0,
            deadline: r.head.deadline,
            long: false,
            what,
        };
        let body = r.body.inline();
        if self.grants.contains(&badge) {
            let mut all = GROUPS.into_iter().filter(|_| r.head.method == 1);
            let groups = all.find(|g| body == bind_body(*g))?;
            return Some(sent(What::Bind { groups }));
        }
        if let Some(m) = aspis_call::protocol::ProtocolMethod::from_number(r.head.method) {
            return Some(sent(match ProtocolRequest::decode(m, body, 0).ok()? {
                ProtocolRequest::SessionDup => What::Dup,
                ProtocolRequest::SessionClose => What::Close,
                ProtocolRequest::SessionExported { peer } => What::Exported { peer },
                ProtocolRequest::StreamClose { stream } => What::StreamClose { stream },
                ProtocolRequest::StreamReady { stream } => What::StreamReady { stream },
                ProtocolRequest::StreamNext {
                    stream,
                    after,
                    max_items,
                } => What::Next {
                    stream,
                    after,
                    credit: max_items,
                },
            }));
        }
        let m = r.head.method;
        let known = (method::RUN..=method::HERE).contains(&m) && m != UNKNOWN;
        let &[how, a, b, c, d, 0] = body else {
            return None;
        };
        let ask = Ask {
            how,
            n: u32::from_be_bytes([a, b, c, d]),
            caps: 0,
        };
        // The model's fixture gives at most three, and this many octets. A
        // body to store follows what the message asks.
        let fits = match m {
            method::BIG | method::VIEW => ask.n <= 4_000,
            method::STORE => ask.n == 0,
            _ => true,
        };
        (known && fits && how <= how::LATE_FAIL).then(|| {
            sent(What::Counter {
                method: r.head.method,
                ask,
                arg: None,
            })
        })
    }

    /// Names what the session that mints did.
    fn saw_minter(&mut self, got: &Got) {
        self.kinds.push(match (&got.error, got.method) {
            _ if got.replayed => return,
            (Some(e), _) if e.key.interface == grants::ID => match e.key.code {
                1 => "number_in_use",
                2 => "no_such_grant",
                3 => "no_such_group",
                4 => "too_many_grants",
                5 => "already_allowed",
                // The sixth needs more interfaces than the counter's two.
                7 => "remote_unsupported",
                c => panic!("the minter's error {c}"),
            },
            (None, 1) => "minted",
            (None, 2) => "minter-ended",
            (None, 3) => "allowed",
            _ => return,
        });
    }

    /// Names what a message did.
    fn saw(
        &mut self,
        octets: &[u8],
        shaped: bool,
        sent: Option<&Sent>,
        got: &Got,
        ran: u32,
        long: bool,
    ) {
        let kinds = &mut self.kinds;
        if got.method == 0 {
            kinds.push("method-0");
        }
        if !shaped {
            kinds.push(match got.error {
                Some(_) => "raw-refused",
                None => "raw-accepted",
            });
        }
        if let Some(e) = &got.error {
            if e.key.interface != grants::ID {
                kinds.push(e.name.unwrap_or("own"));
            }
            let late = |s: &Sent| s.deadline != 0 && s.id != [0; 16];
            if e.name == Some("overloaded")
                && e.disposition == idl_rt::error::Disposition::NONE
                && sent.is_some_and(late)
            {
                kinds.push("late");
            }
            if e.name == Some("overloaded") && e.retry_after.is_some() {
                match got.method {
                    method::VIEW => kinds.push("no-buffer"),
                    0xFF01 => kinds.push("item-refused"),
                    _ => {}
                }
            }
        }
        if ran > 0 {
            kinds.push("ran");
        }
        if got.replayed {
            kinds.push("replayed");
        }
        if long {
            kinds.push("reply-spilled");
        }
        if got.caps.len() == 3 {
            kinds.push("gave-3");
        }
        if octets.get(1) == Some(&kind::CANCEL) && got.error.is_none() {
            kinds.push("canceled");
        }
        match got.answer {
            Answer::Reply { stream: true } => kinds.push("opened"),
            Answer::Item => kinds.push("item"),
            Answer::End => kinds.push("end"),
            _ => {}
        }
        let Some(s) = sent.filter(|_| got.is_reply()) else {
            return;
        };
        match s.what {
            What::Bind { .. } => kinds.push("bound"),
            What::Dup => kinds.push("dup"),
            What::Close => kinds.push("closed"),
            What::Exported { .. } => kinds.push("exported"),
            What::StreamReady { .. } => kinds.push("ready"),
            What::Counter {
                method: method::STORE,
                ..
            } => kinds.push("stored"),
            What::Counter {
                method: method::NOTE,
                ..
            } => kinds.push(if ran > 0 { "one-way-ran" } else { "mark-seen" }),
            _ => {}
        }
    }

    /// The client reads its answer.
    fn learn(&mut self, badge: u64, octets: &[u8], got: &Got) {
        for c in &got.caps {
            if let Some(b) = self.desk.port.badge(*c)
                && !self.sessions.contains(&b.0)
            {
                self.sessions.push(b.0);
            }
        }
        match got.answer {
            Answer::Reply { stream: true } if !got.replayed => {
                let (o, _) = StreamOpen::decode(&got.body).expect("a server's own");
                self.streams.push_back(Watched {
                    badge,
                    id: o.stream,
                    cookie: self.desk.net.borrow().shop.newest(),
                    after: 0,
                });
                if self.streams.len() > 8 {
                    self.streams.pop_front();
                }
            }
            Answer::Item => {
                let b = aspis_call::stream::StreamBatch::decode(&got.body).expect("its own");
                let id = octets.get(32..36).map(|b| b.try_into().expect("4 octets"));
                if let (Some(id), Some(p)) = (id.map(u32::from_be_bytes), b.last_position()) {
                    for s in &mut self.streams {
                        if s.badge == badge && s.id == id {
                            s.after = p;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn confirm(&mut self, t: ConfirmToken, birth: Option<u64>) {
        let now = self.now();
        let port = self.desk.port.clone();
        let went = self.desk.net.borrow_mut().core.confirmed(t, &port);
        if went {
            self.mints.retain(|m| m.token != Some(t));
        }
        self.kinds
            .push(if went { "confirmed" } else { "confirmed-late" });
        if let (Some(m), Some(birth)) = (&mut self.model, birth)
            && let Err(e) = m.confirmed(birth, went, now)
        {
            panic!("{e}");
        }
    }

    fn end(&mut self, n: usize) {
        if self.model.is_none() {
            // Who knows whether the session that mints is still there?
            return self.end_grant(n as u32);
        }
        if !self.minted.contains(&(n as u32)) {
            return;
        }
        self.kinds.push("end-sessions");
        let now = self.now();
        if let Some(m) = &mut self.model {
            m.tick(now);
        }
        self.desk.end_sessions(n as u32);
        if let Some(m) = &mut self.model {
            m.ended(self.grants[n]);
        }
    }

    /// The same, as the runtime's own program can.
    fn end_grant(&mut self, number: u32) {
        let mut net = self.desk.net.borrow_mut();
        let net = &mut *net;
        let there = self.minted.contains(&number);
        let ended = net.core.end_grant(number, &mut net.shop, &self.desk.port);
        assert_eq!(ended.is_some(), there, "grant {number}");
    }

    fn feed(&mut self, which: u8, what: u8) {
        if self.streams.is_empty() {
            return;
        }
        let s = self.streams[usize::from(which) % self.streams.len()];
        let mut net = self.desk.net.borrow_mut();
        let Some(f) = net.shop.feeds.get_mut(&s.cookie) else {
            return;
        };
        if what & 7 == 7 {
            f.end = Some(Pulled::End(EndReason::COMPLETE));
            if let Some(m) = &mut self.model {
                m.complete(s.badge, s.id);
            }
        } else if f.items.len() < 64 {
            net.shop.push(s.cookie);
            let p = *net.shop.feeds[&s.cookie].items.last().expect("pushed");
            if let Some(m) = &mut self.model {
                m.item(s.badge, s.id, p);
            }
        }
    }

    /// The kernel's own message, or a client's fault on its session.
    fn kernel(&mut self, value: u8, thaws: u8, octets: &[u8]) {
        let fault = |m| request(m, RequestId::KERNEL, 0, &[0; 8]);
        let octets = match octets {
            [] if thaws & 2 != 0 => fault(EVENT),
            [] => fault(FAULT),
            o => o[..o.len().min(2048)].to_vec(),
        };
        if value & 0x80 != 0 {
            // The client made its session its fault handler.
            self.kinds.push("own-fault");
            let badge = self.badge(value & 0x7F);
            return self.message(badge, &octets, Vec::new(), None, Fate::Later, false);
        }
        // Values from 100 on are nobody's.
        let badge = Badge::kernel(u64::from(value) * 5).expect("in range").0;
        let now = self.now();
        let mut net = self.desk.net.borrow_mut();
        // No message arrives while the reply objects are all held.
        while net.core.held() > self.limits.spare_replies {
            net.core.released_held();
        }
        net.shop.thaws = thaws & 1 != 0;
        let held = net.core.held();
        let came = net.deliver_raw(badge, &octets, &[]);
        self.kinds.push(match came {
            Came::Answer {
                octets: a,
                caps,
                confirm,
            } => {
                assert!(confirm.is_none() && caps.is_empty());
                assert_eq!(a.get(1), Some(&kind::REPLY), "an error to the kernel");
                assert!(value < 20 && net.shop.thaws, "nobody's object resumes");
                "kernel-answered"
            }
            Came::Nothing => "kernel-event",
            Came::Hold { stall } => {
                assert_eq!(net.core.held(), held + 1);
                assert_eq!(stall, held >= self.limits.spare_replies);
                if stall { "kernel-stall" } else { "kernel-held" }
            }
        });
        if thaws & 4 != 0 {
            net.core.released_held();
        }
        drop(net);
        assert!(
            self.desk.port.readied().is_empty(),
            "a buffer for the kernel"
        );
        if let Some(m) = &mut self.model {
            m.tick(now);
        }
        self.end_mints(now);
        self.check_grants();
        self.saw_ended();
    }

    /// Names how the badges that nobody has ended.
    fn saw_ended(&mut self) {
        if let Some(m) = &mut self.model {
            self.kinds.extend(m.took_back());
        }
    }

    /// What the server holds is what the model says.
    fn balance(&mut self) {
        let net = self.desk.net.borrow();
        assert!(net.core.cache().free_cells_are_zero());
        assert!(net.core.held() <= self.limits.spare_replies + 1);
        let port = &self.desk.port;
        for (i, l) in &self.lent {
            assert!(port.buffer(*i) == l.body, "buffer {i} was written over");
        }
        for (cookie, (ec, last)) in &self.counts {
            // An item comes in a record of its own.
            assert!(
                net.shop.feeds.contains_key(cookie) || port.advances(*ec) == last + 1,
                "a stream ended, and its eventcount says nothing"
            );
        }
        let open = net.shop.feeds.iter();
        self.counts = open
            .map(|(c, f)| (*c, (f.eventcount, port.advances(f.eventcount))))
            .collect();
        let Some(m) = &self.model else {
            return;
        };
        let now = self.now();
        let reg = net.core.registry();
        for a in 1..m.accounts() {
            let Some(row) = reg.grant_of(a as u32 - 1) else {
                continue;
            };
            let p = reg.payer_of(row);
            let (least, most) = (m.holds(a, now, false), m.holds(a, now, true));
            for (k, least, most) in [
                (Kind::Badge, least.badges, most.badges),
                (Kind::Held, least.held, most.held),
                (Kind::Stream, least.streams, most.streams),
                (Kind::Cell, least.cells, most.cells),
                (Kind::Mark, least.marks, most.marks),
                (Kind::FarCell, least.far_cells, most.far_cells),
                (Kind::FarMark, least.far_marks, most.far_marks),
            ] {
                let held = u32::from(reg.accounts.held(p, k));
                assert!(
                    (least..=most).contains(&held),
                    "account {a} holds {held} {k:?}, not {least} to {most}"
                );
            }
        }
        // Whose badge is another node's, and which one's.
        for b in &self.sessions {
            let has = reg.session_on(Badge(*b)).map(|(_, s)| (s.remote, s.peer));
            assert_eq!(has, m.away(*b), "badge {b:x}");
            if matches!(has, Some((_, Some(_)))) {
                self.kinds.push("peer-believed");
            }
        }
        let (least, most) = m.slots(now);
        let slots = self.desk.port.slots() - self.start;
        assert!(
            (least..=most).contains(&slots),
            "{slots} slots, not {least} to {most}"
        );
    }

    /// Every session ends, and nothing is left.
    fn finish(&mut self) {
        self.desk.port.leave_room(None);
        for n in 0..3 {
            self.end(n);
            self.balance();
        }
        for n in self.minted.clone() {
            self.end_grant(n);
            self.balance();
        }
        // The session that mints, and what it was dup'd to.
        self.model = None;
        {
            let mut net = self.desk.net.borrow_mut();
            let net = &mut *net;
            net.core
                .end_sessions_of(Payer::SERVER, &mut net.shop, &self.desk.port);
        }
        self.balance();
        let net = self.desk.net.borrow();
        assert!(net.core.cache().is_empty(), "an answer outlived its badge");
        assert!(net.core.streams().is_empty(), "a stream outlived it");
        assert!(net.shop.feeds.is_empty(), "a source wasn't told");
        let left = OWN_SLOTS + self.minted.len();
        assert_eq!(self.desk.port.slots(), left, "the server's slots");
    }
}

/// A shaped message's octets.
fn octets(s: &Sent) -> Vec<u8> {
    let id = RequestId(s.id);
    let protocol = |r: ProtocolRequest| {
        let mut buf = [0; 32];
        let mut w = Writer::new(&mut buf);
        r.encode(&mut w).expect("in bounds");
        let n = w.len();
        request(r.method().number(), id, s.deadline, &buf[..n])
    };
    match s.what {
        What::Counter { method, ask, .. } => {
            request(method, id, s.deadline, &fixtures::body(method, &ask))
        }
        What::Bind { groups } => request(1, id, s.deadline, &bind_body(groups)),
        What::Dup => protocol(ProtocolRequest::SessionDup),
        What::Close => protocol(ProtocolRequest::SessionClose),
        What::Exported { peer } => protocol(ProtocolRequest::SessionExported { peer }),
        What::StreamClose { stream } => protocol(ProtocolRequest::StreamClose { stream }),
        What::StreamReady { stream } => protocol(ProtocolRequest::StreamReady { stream }),
        What::Next {
            stream,
            after,
            credit,
        } => protocol(ProtocolRequest::StreamNext {
            stream,
            after,
            max_items: credit,
        }),
        What::Cancel => {
            let mut buf = [0; Cancel::LEN];
            let c = Cancel {
                info: Info::NONE,
                method: 1,
                id,
            };
            c.encode(&mut Writer::new(&mut buf)).expect("24 octets");
            buf.to_vec()
        }
    }
}

/// A script's records, whole ones only.
fn records(mut script: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (&[op, a, b], rest) = script.split_first_chunk::<3>()?;
        let n = usize::from(u16::from_be_bytes([a, b])).min(rest.len());
        let (payload, rest) = rest.split_at(n);
        script = rest;
        Some((op, payload))
    })
}

fn run_server(data: &[u8], wrong: Wrong<'_>, told: Told) -> Vec<&'static str> {
    let Some((&first, script)) = data.split_first() else {
        return vec![];
    };
    let mut w = World::new(first, wrong, told);
    for (i, (op, payload)) in records(script).enumerate() {
        if i == RECORDS {
            w.kinds.push("too-many-records");
            break;
        }
        w.step(op, payload, i % 16 == 0);
    }
    w.finish();
    let mut kinds = w.kinds;
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// `call-server`: a script against a server's runtime (module docs).
pub fn server(data: &[u8]) {
    run_server(data, &|_, _| {}, Told::Right);
}

/// [`server`], against a wrong server (`tests/oracles.rs`).
pub fn server_with(data: &[u8], wrong: Wrong<'_>) {
    run_server(data, wrong, Told::Right);
}

/// [`server`], against one that hears something else of the answers that nobody
/// got (`tests/oracles.rs`).
pub fn server_told(data: &[u8], told: Told) {
    run_server(data, &|_, _| {}, told);
}

/// The kinds an input reaches in `call-server`.
pub fn server_kinds(data: &[u8]) -> Vec<&'static str> {
    run_server(data, &|_, _| {}, Told::Right)
}

/// A script, record by record.
pub struct Script(pub Vec<u8>);

impl Script {
    pub fn new(profile: u8) -> Script {
        Script(vec![profile])
    }

    pub fn add(mut self, op: u8, payload: &[u8]) -> Script {
        self.0.push(op);
        let n = u16::try_from(payload.len()).expect("a record's length");
        self.0.extend(n.to_be_bytes());
        self.0.extend_from_slice(payload);
        self
    }

    fn shaped(self, badge: u8, pick: u8, how: u8, n: u8, id: u8) -> Script {
        self.add(op::SHAPED, &[badge, pick, how, n, id, 0, 0, 2])
    }

    /// A session through grant 0, whose badge 7 then is.
    fn bound(self) -> Script {
        self.shaped(0, 12, 0, 0, 1)
    }

    fn pass(self, counts: u32) -> Script {
        self.add(op::PASS, &counts.to_be_bytes())
    }

    /// The same, whose answer nobody gets.
    fn lost(self, badge: u8, pick: u8, id: u8) -> Script {
        self.add(op::SHAPED, &[badge, pick, 0, 0, id, 0, 0, 3])
    }

    fn raw(self, badge: u8, caps: &[u8], octets: &[u8]) -> Script {
        let head = [&[badge, caps.len() as u8], caps].concat();
        self.add(op::RAW, &[&head, octets].concat())
    }
}

/// `call-server`'s generated seeds: a script for each thing a server does,
/// every message of `grammars/call-header.vectors` on a live session, on a
/// grant and to the kernel's badge, seeded scripts of shaped records, and
/// the longest.
pub fn server_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, s: Script| out.push((name.into(), s.0));
    let new = || Script::new(0).bound();
    add("retry", {
        let s = new().shaped(7, 0, 0, 0, 5).shaped(7, 0, 0, 0, 5);
        let s = s.shaped(7, 0, 0, 1, 5).add(op::CONFIRM, &[1]);
        let s = s.add(op::CONFIRM, &[1]).shaped(7, 0, 0, 0, 5);
        s.pass(61_000).shaped(7, 0, 0, 0, 5)
    });
    add(
        "one-way-twice",
        new().shaped(7, 2, 0, 0, 5).shaped(7, 2, 0, 0, 5),
    );
    add("ends", {
        (1..5).fold(new(), |s, how| {
            s.shaped(7, 0, how, 0, how).shaped(7, 0, how, 0, how)
        })
    });
    for p in 0..3 {
        let many = |pick: u8| {
            (0..14).fold(Script::new(p).bound(), |s, i| {
                s.shaped(7, pick, 0, 3, 10 + i)
            })
        };
        for (pick, name) in [
            (0, "cells"),
            (2, "marks"),
            (4, "held"),
            (5, "sessions"),
            (6, "streams"),
            (7, "spilled"),
            (14, "dups"),
        ] {
            add(&format!("fill-{name}-{p}"), many(pick));
        }
        let binds = (0..14).fold(Script::new(p), |s, i| s.shaped(i % 3, 12, 0, 0, 10 + i));
        add(&format!("fill-binds-{p}"), binds);
    }
    add(
        "long-reply",
        new().add(op::SHAPED, &[7, 7, 0, 250, 5, 0, 0, 2]),
    );
    add("stream", {
        let s = new().shaped(7, 6, 0, 0, 5);
        let s = s.add(op::FEED, &[0, 0]).add(op::FEED, &[0, 0]);
        let s = s.shaped(7, 20, 0, 0, 6).shaped(7, 17, 0, 0, 7);
        let s = s.shaped(7, 17, 0, 0, 8).add(op::FEED, &[0, 7]);
        let s = s.shaped(7, 17, 0, 0, 9).shaped(7, 17, 0, 0, 10);
        let s = s.shaped(7, 19, 0, 0, 11).shaped(7, 6, 0, 0, 12);
        s.pass(120_000)
            .shaped(7, 17, 0, 0x10, 13)
            .shaped(7, 19, 0, 0xF0, 14)
    });
    add("late", {
        let at = |d: u8| [7, 0, 0, 0, d, 0, d, 2];
        new()
            .add(op::SHAPED, &at(1))
            .add(op::SHAPED, &at(9))
            .add(op::SHAPED, &[7, 0, 0, 0, 5, 0xFF, 0xFF, 2])
    });
    add("arguments", {
        [[0, 2, 1], [2, 2, 5], [6, 0, 5], [36, 3, 5], [5, 4, 0]]
            .iter()
            .enumerate()
            .fold(new(), |s, (i, c)| {
                let head = [7, 3, 0, 0, 20 + i as u8, 0, 0, 2, 3];
                let p = [&head[..], &c.map(|c: u8| if c == 0 { 42 } else { c })].concat();
                s.add(op::SHAPED, &p)
            })
    });
    add("spilled-request", {
        let p = |pick, id| [7, pick, 0, 0, id, 0, 0, 6, 1, 42];
        new().add(op::SHAPED, &p(0, 5)).add(op::SHAPED, &p(3, 6))
    });
    // A long request twice, and a long answer to one.
    add("long-requests", {
        let p = |pick, n, id| [7, pick, 0, n, id, 0, 0, 6];
        let s = new().add(op::SHAPED, &p(21, 250, 5));
        let s = s.add(op::SHAPED, &p(21, 250, 5));
        let s = s.add(op::SHAPED, &p(21, 0, 6));
        s.add(op::SHAPED, &p(22, 250, 7)).shaped(7, 22, 0, 1, 8)
    });
    // Two badges of an account that has one buffer, and as many as it may
    // have of those that are shared.
    for p in 0..3 {
        add(&format!("buffers-{p}"), {
            let s = (1..4).fold(Script::new(p), |s, i| s.shaped(0, 12, 0, 0, i));
            let s = (0..8).fold(s, |s, i| s.shaped(7 + i % 4, 22, 0, 100, 10 + i));
            let s = s.pass(40).shaped(8, 22, 0, 100, 20).pass(12);
            let s = (0..4).fold(s, |s, i| s.shaped(7 + i, 22, 0, 90, 30 + i));
            // One ends, and leaves its own.
            let s = s.shaped(7, 15, 0, 0, 40).shaped(9, 22, 0, 90, 41);
            // Then the kernel doesn't take one back, three times.
            (0..3).fold(s, |s, i| {
                s.add(op::SLOW, &[0, 0, 0x40]).shaped(8, 22, 0, 80, 50 + i)
            })
        });
    }
    // An account borrows a shared buffer at the end of each loan, for another
    // badge each time. Then all its badges ask at once.
    add("borrowed-in-turn", {
        let s = (1..5).fold(Script::new(0), |s, i| s.shaped(0, 12, 0, 0, i));
        let s = (1..4).fold(s, |s, i| {
            let s = s.shaped(7, 22, 0, 100, 10 + 2 * i);
            s.shaped(7 + i, 22, 0, 100, 11 + 2 * i).pass(60)
        });
        (0..4).fold(s, |s, i| s.shaped(7 + i, 22, 0, 100, 30 + i))
    });
    add("long-items", {
        let s = Script::new(1).bound().shaped(0, 12, 0, 0, 2);
        let s = s.shaped(7, 23, 0, 0, 5).shaped(7, 17, 0, 0, 6);
        let s = s.add(op::FEED, &[0, 0]).add(op::FEED, &[0, 0]);
        let s = s.shaped(8, 22, 0, 100, 7).shaped(7, 17, 0, 0, 8);
        let s = s.pass(60).shaped(7, 17, 0, 1, 9).shaped(8, 22, 0, 100, 10);
        s.add(op::FEED, &[0, 7]).shaped(7, 17, 0, 0, 11)
    });
    add("lost-and-dead", {
        let s = new().add(op::SHAPED, &[7, 0, 0, 0, 5, 0, 0, 3]);
        let s = s.shaped(7, 16, 0, 0, 5).shaped(7, 15, 0, 0, 6);
        let s = s.shaped(7, 0, 0, 0, 5).add(op::END, &[0]).bound();
        (0..7).fold(s, |s, b| s.shaped(b, 0, 0, 0, 9))
    });
    // Badges in answers that nobody got: one that isn't kept, and some that
    // are until they expire.
    add("lost-badges", {
        let s = (0..10).fold(new(), |s, i| s.lost(7, 14, 5 + i));
        (0..3).fold(s, |s, i| {
            let s = s.lost(7, 5, 20 + i).lost(0, 12, 30 + i);
            s.shaped(7, 1, 0, 0, 40 + i).pass(61_000)
        })
    });
    // One that a retry gets. Then its answer is lost once more, and with it
    // go those that nobody got through it.
    add("lost-then-had", {
        let s = new().lost(7, 5, 5).shaped(7, 5, 0, 0, 5).pass(61_000);
        let s = s.shaped(8, 1, 0, 0, 6).lost(7, 5, 7).shaped(7, 5, 0, 0, 7);
        let s = s.lost(7, 5, 7).lost(9, 5, 8).lost(9, 14, 9);
        s.pass(61_000).shaped(9, 1, 0, 0, 10).shaped(8, 1, 0, 0, 11)
    });
    // The badge that asked goes.
    add("lost-then-closed", {
        let s = new().shaped(0, 12, 0, 0, 2).lost(7, 5, 5).lost(7, 5, 6);
        s.shaped(7, 15, 0, 0, 7).shaped(8, 1, 0, 0, 8)
    });
    add("no-room", {
        [4, 5, 6, 7, 14, 22].iter().fold(new(), |s, &pick| {
            (0..3).fold(s, |s, room| {
                s.add(op::SLOW, &[1, 0, 0x80 | room])
                    .shaped(7, pick, 0, 250 | 3, pick * 4 + room)
            })
        })
    });
    add("kernel", {
        let k = |s: Script, v: u8, t: u8| s.add(op::KERNEL, &[v, t]);
        let s = k(k(k(new(), 1, 1), 1, 0), 1, 0);
        let s = k(k(k(s, 1, 2), 30, 0), 1, 4);
        k(k(k(s, 0x80 | 7, 0), 1, 0), 1, 0)
    });
    add("kernel-no-spares", {
        let k = |s: Script, v: u8, t: u8| s.add(op::KERNEL, &[v, t]);
        k(k(Script::new(2).bound(), 1, 0), 1, 1)
    });
    let whole = |method: u16, body: &[u8]| {
        let mut id = [0x44; 16];
        id[0] = method as u8;
        request(method, RequestId(id), 0, body)
    };
    // Methods that a session or a grant doesn't have, and a body with a
    // field of a later minor.
    add("raw-methods", {
        let new_field = [&[0u8, 0, 0, 0, 0, 0][..], &[0]].concat();
        let s = new().raw(7, &[], &whole(12, &[]));
        let s = s.raw(7, &[], &whole(10, &[0; 6]));
        let s = s.raw(7, &[], &whole(0, &[0; 6]));
        let s = s
            .raw(7, &[], &whole(1, &new_field))
            .raw(0, &[], &whole(2, &[]));
        let s = s.raw(7, &[], &whole(4, &[0, 0, 0, 0, 0, 9]));
        let s = s.raw(7, &[2, 2], &whole(1, &[0; 6]));
        // An extension that it must know, and doesn't.
        let mut critical = whole(1, &[0; 6]);
        critical[6] += 1;
        critical.splice(32..32, [0x89, 0, 0, 0, 0, 0, 0, 0]);
        s.raw(7, &[2, 2, 2, 2], &whole(1, &[0; 6]))
            .raw(7, &[], &critical)
    });
    // Deadlines at the end of the count, where a sum with one has no room in 64
    // bits. Their answers and marks stay for good, a session may have two of
    // each, and the refusal of a third says how long the first one stays.
    add("far-deadlines", {
        let far = |s: Script, method: u16, id: u8, short: u64| {
            let octets = request(method, RequestId([id; 16]), u64::MAX - short, &[0; 6]);
            s.raw(7, &[], &octets)
        };
        [method::RUN, method::NOTE].iter().fold(new(), |s, &m| {
            let id = 0x60 + m as u8 * 8;
            let s = (0..3).fold(s, |s, i| far(s, m, id + i, u64::from(i)));
            far(s.pass(61_000), m, id, 0).shaped(7, 0, 0, 0, id)
        })
    });
    add("raw-binds", {
        let b = bind_body(None);
        let field = |tag: u8, value: &[u8]| {
            let mut b = b.clone();
            let at = b.len() - 4;
            b[at + 3] = 1;
            b.extend([0, tag]);
            b.extend((value.len() as u32).to_be_bytes());
            b.extend_from_slice(value);
            b
        };
        let other = |at: usize| {
            let mut b = b.clone();
            b[at] ^= 0x40;
            b
        };
        let bodies = [
            field(1, &[7; 32]),
            field(5, &[0, 0, 0, 1, 0, 0, 0, 4, b'r', b'a', b'r', b'e']),
            field(5, &[0, 0, 0, 1, 0, 0, 0, 4, b'n', b'o', b'n', b'e']),
            field(6, &[0, 9, 0, 0, 0, 0]),
            field(9, &[]),
            other(0),
            other(33),
            other(34),
            other(35),
            b.clone(),
        ];
        bodies
            .iter()
            .enumerate()
            .fold(Script::new(0), |s, (i, b)| {
                let id = RequestId([0x55 + i as u8; 16]);
                s.raw(0, &[], &request(1, id, 0, b))
            })
            // A session with the rare group alone.
            .raw(7, &[], &whole(1, &[0; 6]))
            .raw(8, &[], &whole(1, &[0; 6]))
            .raw(9, &[], &whole(1, &[0; 6]))
    });
    // The minter's own methods, on its badge: 5.
    let mint_for = |number: u32, remote: bool| {
        encoded(|w| {
            let req = minter::mint::Request {
                number,
                object: None,
                role: None,
                label: "more".into(),
                remote,
                unknown_: Unknown::default(),
            };
            req.encode(w, &EncodeCx::ANY)
        })
    };
    let mint = |number| mint_for(number, false);
    let allow = |number: u32, interface: [u8; 32], major: u16, group: Option<&str>| {
        let names: Vec<Str<'_>> = group.into_iter().map(Str::from).collect();
        encoded(|w| {
            let req = minter::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface,
                    major,
                    groups: group.map(|_| Seq::Slice(&names)),
                    unknown_: Unknown::default(),
                },
                unknown_: Unknown::default(),
            };
            req.encode(w, &EncodeCx::ANY)
        })
    };
    let ends = |number: u32| {
        encoded(|w| {
            let req = minter::end_sessions::Request {
                number,
                unknown_: Unknown::default(),
            };
            req.encode(w, &EncodeCx::ANY)
        })
    };
    let ask = |s: Script, id: u8, method: u16, body: &[u8]| {
        s.raw(5, &[], &request(method, RequestId([id; 16]), 0, body))
    };
    let two = 3 * TWO_GRANTS;
    let counter = COUNTER.id;
    add("minter-refuses", {
        let s = ask(Script::new(0).bound(), 1, 1, &mint(0));
        let s = ask(s, 2, 1, &mint(7));
        let s = ask(s, 3, 2, &ends(7));
        let s = ask(s, 4, 3, &allow(7, counter, 1, None));
        let s = ask(s, 5, 3, &allow(0, counter, 1, None));
        let s = ask(s, 6, 3, &allow(0, counter, 9, None));
        let s = ask(s, 7, 3, &allow(0, [9; 32], 1, None));
        let s = ask(s, 8, 3, &allow(0, counter, 1, Some("none")));
        let s = ask(s, 9, 1, &mint_for(7, true));
        // The model still holds.
        s.shaped(7, 0, 0, 0, 5)
    });
    // A network server's session and its dup, one that a method gave, and a
    // badge that a local client passed on: each named, twice for one, and
    // asked for what only this node's clients have.
    for p in 0..3 {
        add(&format!("remote-{p}"), {
            let s = Script::new(3 * REMOTE + p);
            let s = s.shaped(1, 12, 0, 0, 1).shaped(0, 12, 0, 0, 2);
            let s = s.shaped(7, 25, 0, 1, 3).shaped(7, 14, 0, 0, 4);
            let s = s.shaped(9, 25, 0, 2, 5).shaped(8, 14, 0, 0, 6);
            let s = s.shaped(10, 25, 0, 3, 7).shaped(7, 5, 0, 0, 8);
            (7..12).fold(s, |s, badge| {
                [0, 24, 2].iter().fold(s, |s, pick| {
                    let id = 20 + badge * 4 + pick / 8;
                    s.shaped(badge, *pick, 0, 0, id)
                        .shaped(badge, *pick, 0, 0, id)
                })
            })
        });
    }
    add("remote-minter", {
        let named = [9; 32];
        let export = ProtocolRequest::SessionExported { peer: named };
        let s = ask(Script::new(3 * REMOTE).bound(), 1, 1, &mint_for(7, true));
        ask(s, 2, export.method().number(), &named)
    });
    add("minter-mints", {
        let s = ask(Script::new(two).bound(), 1, 1, &mint(7));
        let s = ask(s, 1, 1, &mint(7));
        let s = ask(s, 2, 3, &allow(7, counter, 1, Some("rare")));
        // Through the grant, which its client has as badge 8.
        let s = [0, 5, 6]
            .iter()
            .fold(s, |s, how| s.shaped(8, 12, *how, 0, 20 + how));
        let s = s.shaped(9, 10, 0, 0, 9).shaped(9, 0, 0, 0, 10);
        ask(ask(s, 3, 2, &ends(7)), 4, 2, &ends(0)).shaped(9, 10, 0, 0, 11)
    });
    let lost = |s: Script, badge: u8, id: u8, body: &[u8]| {
        let octets = request(1, RequestId([id; 16]), 0, body);
        s.add(op::RAW, &[&[badge, 0x40][..], &octets].concat())
    };
    // Its number is free again, and it isn't once a retry has the answer.
    add("mint-lost", {
        let s = (0..3).fold(Script::new(two).bound(), |s, i| {
            // The number is in use as long as a retry can come.
            let s = lost(s, 5, 1 + i, &mint(7)).pass(59_000);
            let s = ask(s, 0x10 + i, 1, &mint(7));
            let s = lost(s, 5, 1 + i, &mint(7)).pass(2_000);
            s.shaped(7, 1, 0, 0, 5 + i)
        });
        let s = ask(lost(s, 5, 8, &mint(7)), 8, 1, &mint(7));
        let s = s.pass(61_000).shaped(7, 1, 0, 0, 9);
        ask(s, 9, 1, &mint(7)).add(op::KERNEL, &[1, 1])
    });
    // One that is allowed something stays.
    add("mint-lost-and-allowed", {
        let s = lost(Script::new(two).bound(), 5, 1, &mint(7));
        let s = ask(s, 2, 3, &allow(7, counter, 1, None));
        let s = s.pass(61_000).add(op::KERNEL, &[1, 1]);
        ask(s, 3, 1, &mint(7))
    });
    add("mint-lost-by-a-dup", {
        let of = |p: ProtocolRequest| p.method().number();
        let dup = of(ProtocolRequest::SessionDup);
        let close = of(ProtocolRequest::SessionClose);
        let s = ask(Script::new(two), 1, dup, &[]);
        let s = lost(s, 7, 2, &mint(7));
        let s = s.raw(7, &[], &request(close, RequestId([3; 16]), 0, &[]));
        ask(s, 4, 1, &mint(7))
    });
    add("minter-no-room", {
        (0..2).fold(Script::new(two), |s, room| {
            let s = s.add(op::SLOW, &[0, 0, 0x80 | room]);
            ask(s, room, 1, &mint(7))
        })
    });
    add("minter-dup-and-close", {
        // A dup of it is badge 8 then, and mints once it is closed.
        let dup = ProtocolRequest::SessionDup.method().number();
        let close = ProtocolRequest::SessionClose.method().number();
        let s = ask(Script::new(two).bound(), 1, dup, &[]);
        let s = ask(ask(s, 2, close, &[]), 3, 1, &mint(7));
        let mints = request(1, RequestId([4; 16]), 0, &mint(7));
        s.raw(8, &[], &mints).add(op::END, &[1])
    });
    add("raw-close", {
        let close = ProtocolRequest::SessionClose.method().number();
        new().raw(7, &[], &whole(close, &[])).shaped(7, 0, 0, 0, 5)
    });
    for p in 0..3 {
        // Sessions of each part of the interface, and every method on each.
        add(&format!("groups-{p}"), {
            let s = [0, 4, 5, 6, 7]
                .iter()
                .fold(Script::new(3 * NARROW + p), |s, how| {
                    let s = s.shaped(0, 12, *how, 0, 30 + how);
                    s.shaped(2, 12, *how, 0, 40 + how)
                        .shaped(1, 12, *how, 0, 50 + how)
                });
            (7..12).fold(s, |s, badge| {
                [10, 0, 2, 5, 10]
                    .iter()
                    .enumerate()
                    .fold(s, |s, (i, pick)| {
                        s.shaped(badge, *pick, 0, 0, 60 + badge * 5 + i as u8)
                    })
            })
        });
    }
    let mut all = Vec::new();
    for (name, rule, caps, octets) in crate::call_targets::vectors() {
        if rule == "ipc-message" {
            let picks = vec![2; usize::from(caps.min(3))];
            let s = new().raw(7, &picks, &octets).raw(0, &picks, &octets);
            let s = s.add(op::KERNEL, &[&[1, 1][..], &octets].concat());
            all.push((name, s.0));
        }
    }
    out.extend(all);
    for seed in 0..24u64 {
        let mut rng = SplitMix64(seed.wrapping_mul(0x9E37_79B9) + 1);
        let mut s = Script::new(seed as u8).bound();
        for _ in 0..120 {
            let mut b = |n| rng.below(n) as u8;
            s = match b(16) {
                0 => s.pass(u32::from(b(255)) * 300),
                1 | 2 => s.add(op::FEED, &[b(8), b(9)]),
                3 => s.add(op::CONFIRM, &[b(16)]),
                4 => s.add(op::KERNEL, &[b(40), b(8)]),
                5 if b(5) == 0 => s.add(op::END, &[b(3)]),
                6 => s.add(op::SLOW, &[b(4), b(255), 0]),
                _ => {
                    let badge = if b(5) == 0 { b(3) } else { 7 + b(8) };
                    let late = if b(3) == 0 { b(255) } else { 0 };
                    let p = [
                        badge,
                        b(26),
                        b(14),
                        b(255),
                        b(30),
                        late,
                        0,
                        b(8),
                        b(4),
                        b(255),
                        b(255),
                        b(255),
                    ];
                    s.add(op::SHAPED, &p)
                }
            };
        }
        out.push((format!("seeded-{seed}"), s.0));
    }
    let mut long = (0..RECORDS + 8).fold(new(), |s, i| {
        s.raw(
            7,
            &[],
            &[&whole(1, &[0; 6])[..], &vec![0; 180 + i % 3]].concat(),
        )
    });
    long.0.resize(SERVER_MAX, 0);
    out.push(("max-len".into(), long.0));
    out
}
