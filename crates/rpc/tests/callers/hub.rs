// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Hub`], a manager that takes sessions, keeps them and gives them back.

use std::collections::BTreeMap;

use super::*;

pub const HUB: [u8; 32] = [0xAB; 32];

/// Its methods. A body's first octet is a number.
pub mod does {
    /// Keeps what it is given.
    pub const KEEP: u16 = 2;
    /// Closes what it is given.
    pub const DROP: u16 = 3;
    /// Gives what it keeps, and keeps it no more: the first 3.
    pub const BACK: u16 = 4;
    /// Gives so many new sessions of its own, at most 3.
    pub const NEW: u16 = 5;
    /// Refuses, before it does anything.
    pub const REFUSE: u16 = 6;
    /// Keeps what it is given, and fails.
    pub const FAIL: u16 = 7;
    /// Is for clients of its own node only.
    pub const LOCAL: u16 = 8;
    /// Gives a session, and something that is none.
    pub const MIXED: u16 = 9;
    /// The same, with 1 KiB of an answer for each of its number.
    pub const LONG: u16 = 10;
}

/// What it answered to a request: who asked, and what came with it.
#[derive(Clone)]
struct Done {
    octets: Vec<u8>,
    body: Option<Vec<u8>>,
    gives: Vec<Arg>,
    extra: Option<usize>,
    /// Somebody got it.
    delivered: bool,
}

/// A manager whose every badge is counted. It answers a repeat with what it
/// answered first, as each manager does, and takes nothing of it.
#[derive(Default)]
pub struct Hub {
    pub takes: u64,
    /// Its live badges, and which node uses each.
    pub badges: BTreeMap<u32, Option<[u8; 32]>>,
    last: u32,
    /// By the badge and the request's ID.
    done: BTreeMap<(u32, [u8; 16]), Done>,
    pub ran: BTreeMap<[u8; 16], u32>,
    pub kept: Vec<Arg>,
    /// What it has closed, for whoever calls the managers.
    pub closes: Vec<Arg>,
    /// It doesn't know these methods of the protocol.
    pub unknown: Vec<u16>,
    /// It says nothing to these.
    pub silent: Vec<u16>,
    /// Requests that their callers gave up.
    pub canceled: Vec<[u8; 16]>,
    /// How often it was told that a session goes to another node.
    pub exported: usize,
    /// Badges that a test knows to be lost.
    pub lost: Vec<u32>,
}

impl Hub {
    pub fn new(peers: usize) -> (Hub, [Option<NetCap>; PEERS]) {
        let hub = Hub {
            takes: MS,
            last: 100,
            ..Hub::default()
        };
        let grant = |i: usize| (i < peers).then_some(NetCap(i as u32 + 1));
        (hub, std::array::from_fn(grant))
    }

    /// A session for a client of its own node.
    pub fn open(&mut self, peer: Option<[u8; 32]>) -> NetCap {
        self.last += 1;
        self.badges.insert(self.last, peer);
        NetCap(self.last)
    }

    /// Ends the sessions of the answers that nobody ever got, as each manager
    /// does once nobody can ask for them any more.
    pub fn forget(&mut self) {
        for d in self.done.values().filter(|d| !d.delivered) {
            for arg in &d.gives {
                match arg {
                    Arg::Own(cap) => drop(self.badges.remove(&cap.0)),
                    other => self.kept.push(other.clone()),
                }
            }
        }
    }

    /// Forgets every answer, as when the time of each is over.
    pub fn forget_answers(&mut self) {
        self.done.clear();
    }

    fn gives(&mut self) -> Vec<Arg> {
        self.kept.drain(..self.kept.len().min(3)).collect()
    }

    fn does(&mut self, on: NetCap, method: u16, body: &[u8], caps: Vec<Arg>) -> Result<Done, Done> {
        let n = body.first().copied().unwrap_or(0);
        let mut done = Done {
            octets: reply(method, &[n]),
            body: None,
            gives: Vec::new(),
            extra: None,
            delivered: false,
        };
        let peer = self.badges.get(&on.0).copied().flatten();
        let no = |outcome, e: &RpcError<'_>| Done {
            octets: error(method, outcome, e),
            body: None,
            gives: Vec::new(),
            extra: None,
            delivered: false,
        };
        match method {
            1 if on.0 <= 100 => {
                // A node's grant is marked, and so is each of its sessions.
                done.gives.push(Arg::Own(self.open(Some([0; 32]))));
                done.octets = reply(method, &bind_reply());
            }
            does::KEEP => self.kept.extend(caps),
            does::DROP => self.closes.extend(caps),
            does::BACK => done.gives = self.gives(),
            does::NEW => {
                // What a session gives is used from where that is.
                let new = (0..n.min(3)).map(|_| Arg::Own(self.open(peer)));
                done.gives.extend(new);
            }
            does::MIXED => {
                done.gives.push(Arg::Own(self.open(peer)));
                done.extra = Some(1);
            }
            does::LONG => {
                done.gives = self.gives();
                done.body = Some(vec![n; usize::from(n) * 1024]);
            }
            does::FAIL => {
                self.kept.extend(caps);
                let unknown_ = Unknown::default();
                let e = RpcError::Internal(detail::Internal { unknown_ });
                return Ok(no(Outcome::Failed, &e));
            }
            does::LOCAL if peer.is_some() => {
                let unknown_ = Unknown::default();
                let e = RpcError::LocalOnly(detail::LocalOnly { unknown_ });
                return Err(no(Outcome::Refused, &e));
            }
            does::LOCAL => {}
            _ => {
                let unknown_ = Unknown::default();
                let e = RpcError::NoSuchObject(detail::NoSuchObject { unknown_ });
                return Err(no(Outcome::Refused, &e));
            }
        }
        Ok(done)
    }
}

impl Manager for Hub {
    fn take(
        &mut self,
        _: u64,
        on: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        caps: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply> {
        let request = match Message::decode(octets) {
            Ok(Message::Request(request)) => request,
            Ok(Message::Cancel(cancel)) => {
                self.canceled.push(cancel.id.0);
                return None;
            }
            _ => return None,
        };
        let (method, id) = (request.head.method, request.head.id.0);
        let mut answer = Reply::default();
        if on.0 > 100 && !self.badges.contains_key(&on.0) {
            return Some(answer);
        }
        if self.silent.contains(&method) {
            return None;
        }
        if self.unknown.contains(&method) {
            answer.octets = no_such_method(method);
            return Some(answer);
        }
        match method {
            0xFF04 => {
                self.badges.remove(&on.0);
                answer.octets = reply(method, &[]);
            }
            0xFF08 => {
                let peer = self.badges[&on.0];
                answer.caps.push(Arg::Own(self.open(peer)));
                answer.octets = reply(method, &[0, 0, 0, 0, 0, 0]);
            }
            0xFF09 => {
                let peer = octets[octets.len() - 32..].try_into().unwrap();
                self.badges.insert(on.0, Some(peer));
                self.exported += 1;
                answer.octets = reply(method, &[]);
            }
            _ => {
                let before = self.done.get(&(on.0, id)).cloned();
                let replays = before.is_some();
                let body = body.unwrap_or_else(|| request.body.inline().to_vec());
                let done = match before {
                    Some(done) => done,
                    None => match self.does(on, method, &body, caps.clone()) {
                        Ok(done) => {
                            if method != 1 {
                                *self.ran.entry(id).or_default() += 1;
                            }
                            self.done.insert((on.0, id), done.clone());
                            done
                        }
                        Err(no) => {
                            // Who called doesn't hear that they are still
                            // its own. So this closes them, or nobody does.
                            if !waits {
                                self.closes.extend(caps);
                            }
                            no
                        }
                    },
                };
                if waits && let Some(d) = self.done.get_mut(&(on.0, id)) {
                    d.delivered = true;
                }
                answer.octets = done.octets;
                answer.octets[2] |= u8::from(replays);
                answer.extra = done.extra;
                answer.caps = done.gives;
                if let Some(body) = done.body {
                    answer.octets = spilled(&answer.octets, body.len());
                    answer.body = Some(body);
                }
            }
        }
        waits.then_some(answer)
    }
    fn takes(&self) -> u64 {
        self.takes
    }
    fn delete(&mut self, _: NetCap) {}
    fn rights(&self, cap: NetCap) -> Option<Rights> {
        (cap.0 <= 100 || self.badges.contains_key(&cap.0)).then_some(SEND)
    }
    fn ran(&self, id: [u8; 16]) -> u32 {
        self.ran.get(&id).copied().unwrap_or(0)
    }
    fn total(&self) -> u32 {
        self.ran.values().sum()
    }
    fn sessions(&self) -> usize {
        self.badges.len()
    }
    fn end_sessions(&mut self) {
        // Those of this node's own clients go on.
        self.badges.retain(|_, peer| peer.is_none());
    }
    fn closes(&mut self) -> Vec<Arg> {
        std::mem::take(&mut self.closes)
    }
}

/// A bind's reply: the capability's index, a minor and no more.
pub fn bind_reply() -> Vec<u8> {
    let reply = bind::methods::bind::Reply {
        session: idl_rt::cap::CapRef(0),
        minor: 0,
        unknown_: Unknown::default(),
    };
    let mut buf = [0; 64];
    let mut w = Writer::new(&mut buf);
    let cx = &idl_rt::wire::EncodeCx::ANY;
    reply.encode(&mut w, cx, &mut Indexes::default()).unwrap();
    w.written().to_vec()
}

fn reply(method: u16, body: &[u8]) -> Vec<u8> {
    let mut octets = head_of(method, None);
    octets.extend(body);
    octets
}

/// The head of a reply, and where its body is if that isn't behind it.
pub fn head_of(method: u16, at: Option<&SpillRef>) -> Vec<u8> {
    let head = ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method,
    };
    let mut buf = [0; 64];
    let mut w = Writer::new(&mut buf);
    head.encode(&mut w, at).unwrap();
    w.written().to_vec()
}

fn spilled(octets: &[u8], len: usize) -> Vec<u8> {
    let at = SpillRef {
        offset: 0,
        length: len as u64,
    };
    let method = u16::from_be_bytes([octets[4], octets[5]]);
    let mut out = head_of(method, Some(&at));
    out[2] = octets[2];
    out
}
